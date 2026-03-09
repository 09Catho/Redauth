use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone)]
pub struct AuthParams {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CallbackParams {
    pub code: String,
    pub state: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
}

pub fn extract_auth_params(url_str: &str) -> Result<AuthParams> {
    let url = Url::parse(url_str).context("Failed to parse URL")?;

    let mut client_id = String::new();
    let mut redirect_uri = String::new();
    let mut response_type = String::new();
    let mut scope = String::new();
    let mut state = None;
    let mut code_challenge = None;
    let mut code_challenge_method = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "client_id" => client_id = value.into_owned(),
            "redirect_uri" => redirect_uri = value.into_owned(),
            "response_type" => response_type = value.into_owned(),
            "scope" => scope = value.into_owned(),
            "state" => state = Some(value.into_owned()),
            "code_challenge" => code_challenge = Some(value.into_owned()),
            "code_challenge_method" => code_challenge_method = Some(value.into_owned()),
            _ => {}
        }
    }

    if client_id.is_empty() || redirect_uri.is_empty() || response_type.is_empty() {
        anyhow::bail!("Missing required auth parameters");
    }

    Ok(AuthParams {
        client_id,
        redirect_uri,
        response_type,
        scope,
        state,
        code_challenge,
        code_challenge_method,
    })
}

pub fn extract_callback_params(url_str: &str) -> Result<CallbackParams> {
    let url = Url::parse(url_str).context("Failed to parse URL")?;

    let mut code = String::new();
    let mut state = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => code = value.into_owned(),
            "state" => state = Some(value.into_owned()),
            _ => {}
        }
    }

    if code.is_empty() {
        anyhow::bail!("Missing code parameter");
    }

    Ok(CallbackParams { code, state })
}

pub fn extract_token_response(body: &str) -> Result<TokenResponse> {
    let resp: TokenResponse = serde_json::from_str(body).context("Failed to parse token response")?;
    Ok(resp)
}