use super::extractor::{extract_auth_params, extract_callback_params, AuthParams};
use crate::browser::driver::BrowserDriver;
use crate::browser::interceptor::Interceptor;
use crate::config::TargetConfig;
use crate::proxy::mitm::MitmProxy;
use anyhow::Result;

#[derive(Debug, Clone)]
pub struct BaselineFlowResult {
    pub auth_request_url: String,
    pub auth_params: AuthParams,
    pub callback_url: String,
    pub code: String,
    pub state: Option<String>,
}

pub struct FlowRunner {
    pub config: TargetConfig,
    pub driver: BrowserDriver,
    pub proxy: Option<MitmProxy>,
}

impl FlowRunner {
    pub fn new(config: TargetConfig, driver: BrowserDriver, proxy: Option<MitmProxy>) -> Self {
        Self {
            config,
            driver,
            proxy,
        }
    }

    pub async fn run_baseline_flow(&self) -> Result<BaselineFlowResult> {
        let login_url = &self.config.target.login_url;
        self.driver.navigate(login_url).await?;

        if let Some(creds) = &self.config.credentials {
            if let Some(user) = &creds.username {
                let _ = self.driver.fill_field("input[name='username'], input[type='email'], #username, #email", user).await;
            }
            if let Some(pass) = &creds.password {
                let _ = self.driver.fill_field("input[name='password'], input[type='password'], #password", pass).await;
            }
            let _ = self.driver.click("button[type='submit'], input[type='submit'], .submit-btn").await;
        }

        let auth_req = Interceptor::intercept_next_request(&self.driver.page, "/oauth/authorize").await?;
        let auth_request_url = auth_req.url;
        let auth_params = extract_auth_params(&auth_request_url)?;

        let callback_pattern = &self.config.oauth.redirect_uri;
        let callback_req = Interceptor::intercept_next_request(&self.driver.page, callback_pattern).await?;
        let callback_url = callback_req.url;
        let callback_params = extract_callback_params(&callback_url)?;

        Ok(BaselineFlowResult {
            auth_request_url,
            auth_params,
            callback_url,
            code: callback_params.code,
            state: callback_params.state,
        })
    }
}